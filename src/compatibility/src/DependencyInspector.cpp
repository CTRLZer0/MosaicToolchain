/*
 * Mosaic — dependency classification for compatibility reports.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: dependency resolution and SDK-shim classification.
 * Changelog:
 * - 2026-08-28: consume centralized install-name policy and report shim maturity.
 * - 2026-08-27: connect inspection to the category-aware shim registry.
 */
#include <mosaic/compatibility/DependencyInspector.h>

#include <array>
#include <filesystem>
#include <optional>

namespace mosaic::compatibility {

namespace {

bool startsWith(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

std::optional<std::filesystem::path> embeddedPath(const std::filesystem::path& bundle,
                                                  std::string_view installName) {
    std::string relative;
    if (startsWith(installName, "@rpath/")) {
        relative = std::string(installName.substr(7));
    } else if (startsWith(installName, "@loader_path/")) {
        relative = std::string(installName.substr(13));
    } else {
        return std::nullopt;
    }

    const std::array<std::filesystem::path, 5> roots{
        bundle / "Contents" / "Frameworks", bundle / "Frameworks",
        bundle / "Contents" / "MacOS", bundle / "Contents" / "Resources", bundle,
    };
    for (const auto& root : roots) {
        const auto candidate = root / relative;
        std::error_code error;
        if (std::filesystem::is_regular_file(candidate, error)) return candidate;
    }
    return std::nullopt;
}

std::string shimReason(const ShimDescriptor& shim) {
    std::string reason = shim.notes;
    if (!reason.empty() && reason.back() != ' ') reason += ' ';
    reason += "Maturity: ";
    reason += shimMaturityName(shim.maturity);
    reason += '.';
    return reason;
}

}  // namespace

DependencyInspector::DependencyInspector() : registry_(ShimRegistry::makeDefault()) {}

DependencyInspector::DependencyInspector(ShimRegistry registry)
    : registry_(std::move(registry)) {}

core::Status DependencyInspector::inspect(const std::string& bundlePath,
                                          const std::vector<std::string>& installNames,
                                          std::vector<DependencyRecord>& out) const {
    std::error_code error;
    const auto bundle = std::filesystem::weakly_canonical(bundlePath, error);
    if (error || !std::filesystem::is_directory(bundle, error)) {
        return core::Status::error(core::StatusCode::NotFound,
                                   "application bundle directory not found: " + bundlePath);
    }

    std::vector<DependencyRecord> records;
    records.reserve(installNames.size());
    for (const auto& installName : installNames) {
        DependencyRecord record;
        record.installName = installName;
        const auto* shim = registry_.resolveInstallName(installName);
        if (shim != nullptr) {
            record.sdk = shim->sdk;
            record.category = shim->category;
            record.implementation = shim->implementation;
            record.maturity = shim->maturity;
        }

        if (const auto path = embeddedPath(bundle, installName); path.has_value()) {
            record.resolvedPath = path->string();
            record.disposition = DependencyDisposition::Embedded;
            record.reason = "Dependency is supplied by the application bundle and may require preparation.";
        } else if (startsWith(installName, "@rpath/") || startsWith(installName, "@loader_path/")) {
            record.disposition = DependencyDisposition::Missing;
            record.reason = "The install name is relative to the bundle but no matching file was found.";
        } else if (shim != nullptr &&
                   shim->implementation == ShimImplementation::MosaicReimplementation) {
            record.disposition = DependencyDisposition::MosaicImplemented;
            record.resolvedPath = shim->runtimeInstallName;
            record.reason = shimReason(*shim);
        } else if (shim != nullptr &&
                   shim->implementation == ShimImplementation::NativeAugmented) {
            record.disposition = DependencyDisposition::NativeAugmented;
            record.resolvedPath = shim->runtimeInstallName;
            record.reason = shimReason(*shim);
        } else if (shim != nullptr &&
                   shim->implementation == ShimImplementation::NativeForwarded) {
            record.disposition = DependencyDisposition::NativeForwarded;
            record.resolvedPath = shim->runtimeInstallName;
            record.reason = shimReason(*shim);
        } else if (shim != nullptr &&
                   shim->implementation == ShimImplementation::CompatibilityFallback) {
            record.disposition = DependencyDisposition::CompatibilityFallback;
            record.resolvedPath = shim->runtimeInstallName;
            record.reason = shimReason(*shim);
        } else if (startsWith(installName, "/System/Library/") ||
                   startsWith(installName, "/usr/lib/")) {
            record.disposition = DependencyDisposition::HostProvided;
            record.reason = "The dependency uses a system install name and is expected from the host.";
        } else {
            record.disposition = DependencyDisposition::Unsupported;
            record.reason = "No generic Mosaic provider or safe bundle resolution is known for this install name.";
        }
        records.push_back(std::move(record));
    }
    out = std::move(records);
    return core::Status::ok();
}

const char* dependencyDispositionName(DependencyDisposition disposition) {
    switch (disposition) {
        case DependencyDisposition::HostProvided: return "Host provided";
        case DependencyDisposition::NativeForwarded: return "Native forwarded";
        case DependencyDisposition::NativeAugmented: return "Native augmented";
        case DependencyDisposition::MosaicImplemented: return "Mosaic implemented";
        case DependencyDisposition::CompatibilityFallback: return "Compatibility fallback";
        case DependencyDisposition::Embedded: return "Embedded";
        case DependencyDisposition::Missing: return "Missing";
        case DependencyDisposition::Unsupported: return "Unsupported";
        case DependencyDisposition::PreparationRequired: return "Preparation required";
    }
    return "Unknown";
}

}  // namespace mosaic::compatibility
