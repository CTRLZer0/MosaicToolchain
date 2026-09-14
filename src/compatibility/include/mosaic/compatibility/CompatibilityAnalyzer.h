/*
 * Mosaic — application compatibility analysis and reports.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: frontend-independent bundle, dependency and preparation analysis.
 * Changelog:
 * - 2026-08-30: surface Swift/SwiftUI requirements through the shared report.
 * - 2026-08-30: allow portable engine callers to inject a registry snapshot.
 * - 2026-08-27: expose categorized SDK dependency data in reports.
 */
#pragma once

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <mosaic/compatibility/CompatibilityProfile.h>
#include <mosaic/compatibility/DependencyInspector.h>
#include <mosaic/compatibility/ProcessSemantics.h>
#include <mosaic/compatibility/SwiftRuntimeInspector.h>
#include <mosaic/core/Status.h>
#include <mosaic/loader/MachOImageInspector.h>
#include <mosaic/process/ApplicationBundle.h>

namespace mosaic::compatibility {

struct CompatibilityReport {
    ApplicationIdentity identity;
    CompatibilityState state = CompatibilityState::Unsupported;
    ExecutionPreference executionPreference = ExecutionPreference::Auto;
    loader::Architecture architecture = loader::Architecture::Arm64;
    std::string profileID;
    std::string reason;
    std::vector<std::string> findings;
    std::vector<std::string> dependencies;
    std::vector<DependencyRecord> dependencyRecords;
    SwiftRuntimeProfile swiftRuntime;
    ProcessSemanticsProfile processSemantics;
    bool hasEntryPoint = false;
    bool hasCodeSignature = false;

    std::string toMarkdown() const;
};

/// Performs bundle and Mach-O inspection without selecting a frontend or
/// execution backend. It is intentionally generic: application-specific
/// decisions come from CompatibilityDatabase profiles.
class CompatibilityAnalyzer {
public:
    explicit CompatibilityAnalyzer(const CompatibilityDatabase* database = nullptr)
        : database_(database) {}

    CompatibilityAnalyzer(const CompatibilityDatabase* database, ShimRegistry registry)
        : database_(database), dependencyInspector_(std::move(registry)) {}

    core::Status analyze(const std::string& bundlePath, CompatibilityReport& out) const;

private:
    const CompatibilityDatabase* database_ = nullptr;
    process::ApplicationBundle bundleInspector_;
    loader::MachOImageInspector imageInspector_;
    DependencyInspector dependencyInspector_;
    SwiftRuntimeInspector swiftRuntimeInspector_;
    ProcessSemanticsInspector processSemanticsInspector_;
};

}  // namespace mosaic::compatibility
