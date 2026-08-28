/*
 * Mosaic — dependency classification for compatibility reports.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: dependency resolution and SDK-shim classification.
 * Changelog:
 * - 2026-08-28: expose augmented-native routing and shim maturity in reports.
 * - 2026-08-27: connect inspection to the category-aware shim registry.
 */
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <mosaic/compatibility/ShimRegistry.h>
#include <mosaic/core/Status.h>

namespace mosaic::compatibility {

enum class DependencyDisposition {
    HostProvided,
    NativeForwarded,
    NativeAugmented,
    MosaicImplemented,
    CompatibilityFallback,
    Embedded,
    Missing,
    Unsupported,
    PreparationRequired,
};

struct DependencyRecord {
    std::string installName;
    std::string resolvedPath;
    std::string sdk;
    std::string category;
    DependencyDisposition disposition = DependencyDisposition::Missing;
    std::optional<ShimImplementation> implementation;
    std::optional<ShimMaturity> maturity;
    std::string reason;
};

/// Classifies Mach-O install names without loading or redistributing system
/// frameworks. Resolution is descriptive; the execution planner decides
/// whether a missing or embedded dependency is usable.
class DependencyInspector {
public:
    DependencyInspector();
    explicit DependencyInspector(ShimRegistry registry);

    core::Status inspect(const std::string& bundlePath,
                         const std::vector<std::string>& installNames,
                         std::vector<DependencyRecord>& out) const;

    const ShimRegistry& shimRegistry() const { return registry_; }

private:
    ShimRegistry registry_;
};

const char* dependencyDispositionName(DependencyDisposition disposition);

}  // namespace mosaic::compatibility
