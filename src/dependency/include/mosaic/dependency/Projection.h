#pragma once

#include <string>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

namespace mosaic::dependency {

// Stable semantic projections used as invalidation firewalls. These keys omit
// filesystem paths, build metadata and diagnostics that do not affect planning.
// Backends therefore share the same reuse model after normalizing their format.
struct ProjectionKeys {
    std::string closure;
    std::string symbols;
    std::string references;
    std::string types;
    std::string planning;
};

core::Status buildProjectionKeys(const InspectionReport& report, ProjectionKeys& out);

}  // namespace mosaic::dependency
