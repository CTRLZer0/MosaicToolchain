/*
 * Mosaic — cross-platform guest Mach-O closure inspection.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Exposes the loader's dependency/import model to compatibility tooling without
 * relying on host dyld utilities. Frontends may serialize this report for
 * SDK/provider auditing on a different development host.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/loader/MachOLoader.h>

namespace mosaic::compatibility {

struct GuestClosureImport {
    std::string name;
    std::string providerInstallName;
    int32_t libraryOrdinal = 0;
    int64_t addend = 0;
    bool weakImport = false;
};

struct GuestClosureImage {
    std::string path;
    std::string installName;
    loader::Architecture architecture = loader::Architecture::Arm64;
    loader::ImageType type = loader::ImageType::Unknown;
    std::vector<std::string> dependencies;
    std::vector<std::string> runPaths;
    std::vector<GuestClosureImport> imports;
    std::vector<loader::ExportedSymbol> exports;
    bool fixupDiscoveryComplete = false;
};

struct GuestClosureFailure {
    std::string path;
    std::string message;
};

struct GuestClosureReport {
    std::string rootPath;
    std::size_t visitedFiles = 0;
    std::size_t seedImages = 0;
    std::size_t expandedImages = 0;
    std::vector<GuestClosureImage> images;
    std::vector<GuestClosureFailure> failures;
};

struct GuestClosureInspectionOptions {
    std::size_t maximumVisitedFiles = 500'000;
    std::size_t maximumImages = 100'000;
};

class GuestClosureInspector {
public:
    explicit GuestClosureInspector(GuestClosureInspectionOptions options = {})
        : options_(options) {}

    core::Status inspect(const std::string& guestPath, GuestClosureReport& out) const;
    core::Status inspectSeeded(const std::string& guestPath,
                               std::span<const std::string> seedRelativePaths,
                               GuestClosureReport& out) const;

private:
    GuestClosureInspectionOptions options_;
};

}  // namespace mosaic::compatibility
