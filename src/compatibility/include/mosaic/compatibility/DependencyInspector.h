// Mosaic — dependency classification for compatibility reports.
// SPDX-License-Identifier: AGPL-3.0-only
#pragma once

#include <string>
#include <string_view>
#include <vector>

#include <mosaic/core/Status.h>

namespace mosaic::compatibility {

enum class DependencyDisposition {
    HostProvided,
    NativeForwarded,
    MosaicImplemented,
    Embedded,
    Missing,
    Unsupported,
    PreparationRequired,
};

struct DependencyRecord {
    std::string installName;
    std::string resolvedPath;
    DependencyDisposition disposition = DependencyDisposition::Missing;
    std::string reason;
};

/// Classifies Mach-O install names without loading or redistributing system
/// frameworks. Resolution is descriptive; the execution planner decides
/// whether a missing or embedded dependency is usable.
class DependencyInspector {
public:
    core::Status inspect(const std::string& bundlePath,
                         const std::vector<std::string>& installNames,
                         std::vector<DependencyRecord>& out) const;
};

const char* dependencyDispositionName(DependencyDisposition disposition);

}  // namespace mosaic::compatibility
