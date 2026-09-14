/*
 * Mosaic — application compatibility analysis and reports.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: frontend-independent bundle, dependency and preparation analysis.
 * Changelog:
 * - 2026-08-30: include Swift/SwiftUI runtime requirements in analysis output.
 * - 2026-08-27: expose categorized SDK dependency data in reports.
 */
#include <mosaic/compatibility/CompatibilityAnalyzer.h>

#include <algorithm>

#include <mosaic/loader/MachO32Imports.h>
#include <mosaic/loader/MachO32Inspector.h>
#include <filesystem>
#include <sstream>

namespace mosaic::compatibility {

namespace {

std::string architectureName(loader::Architecture architecture) {
    switch (architecture) {
        case loader::Architecture::Armv7: return "ARMv7";
        case loader::Architecture::Armv7s: return "ARMv7s";
        case loader::Architecture::Arm64: return "ARM64";
        case loader::Architecture::Arm64e: return "ARM64e";
        case loader::Architecture::X86_64: return "x86_64";
    }
    return "unknown";
}

std::string frameworkName(const std::string& dependency) {
    const auto framework = dependency.find(".framework/");
    if (framework != std::string::npos) {
        const auto start = dependency.rfind('/', framework == 0 ? 0 : framework - 1);
        const auto begin = start == std::string::npos ? 0 : start + 1;
        return dependency.substr(begin, framework - begin);
    }
    const auto slash = dependency.rfind('/');
    return slash == std::string::npos ? dependency : dependency.substr(slash + 1);
}

}  // namespace

core::Status CompatibilityAnalyzer::analyze(const std::string& bundlePath,
                                             CompatibilityReport& out) const {
    process::ApplicationInfo application;
    auto status = bundleInspector_.inspect(bundlePath, application);
    if (!status) return status;

    loader::ImageInfo image;
    status = loader_.inspectImage(application.executablePath, image);
    if (!status) {
        status = loader::MachO32Inspector().inspectImage(application.executablePath, image);
        if (!status) return status;
        std::vector<loader::ImportedSymbol> imports;
        status = loader::MachO32Imports::decode(application.executablePath, image, imports);
        if (!status) return status;
        image.importedSymbols.reserve(imports.size());
        for (const auto& imported : imports) image.importedSymbols.push_back(imported.name);
    }

    CompatibilityReport report;
    report.identity = {application.bundleIdentifier, application.executableName,
                       application.version};
    report.architecture = image.architecture;
    report.hasEntryPoint = image.entryPointOffset.has_value();
    report.hasCodeSignature = image.codeSignature.has_value();
    report.swiftRuntime = swiftRuntimeInspector_.inspect(image);
    report.processSemantics = processSemanticsInspector_.inspect(image);
    for (const auto& dependency : image.dependencies) {
        const auto name = frameworkName(dependency);
        if (std::find(report.dependencies.begin(), report.dependencies.end(), name) ==
            report.dependencies.end()) {
            report.dependencies.push_back(name);
        }
    }
    status = dependencyInspector_.inspect(application.bundlePath, image.dependencies,
                                          report.dependencyRecords);
    if (!status) return status;

    const auto profile = database_ == nullptr ? std::nullopt : database_->resolve(report.identity);
    if (profile.has_value()) {
        report.profileID = profile->id;
        report.state = profile->state;
        report.executionPreference = profile->executionPreference;
        if (!profile->notes.empty()) report.findings.push_back(profile->notes);
    } else {
        report.state = CompatibilityState::Experimental;
        report.reason = "No declarative compatibility profile matched this application.";
        report.findings.push_back(report.reason);
    }

    if (report.swiftRuntime.usesSwiftUI) {
        report.findings.push_back(
            "SwiftUI dependency detected; native forwarding requires a verified version-gated semantic contract set.");
    }
    if (!report.swiftRuntime.privateFrameworkDependencies.empty()) {
        report.findings.push_back(
            "SwiftUI-related private framework dependencies require explicit compatibility contracts.");
    }
    if (report.processSemantics.strategy == ProcessExecutionStrategy::ForkExecRewrite) {
        report.findings.push_back(
            "Process engine: fork/vfork usage is a candidate for broker-backed fork->exec rewriting.");
    } else if (report.processSemantics.strategy == ProcessExecutionStrategy::GuestProcessClone) {
        report.findings.push_back(
            "Process engine: transparent fork semantics require a guest process-clone backend.");
    } else if (report.processSemantics.strategy == ProcessExecutionStrategy::Brokered) {
        report.findings.push_back(
            "Process engine: subprocess operations can be routed through the Mosaic command broker.");
    }

    if (image.architecture == loader::Architecture::X86_64) {
        report.state = CompatibilityState::Unsupported;
        report.reason = "The executable has no native ARM64 slice for this device.";
        report.findings.push_back(report.reason);
    } else if (!report.hasEntryPoint) {
        report.state = CompatibilityState::Unsupported;
        report.reason = "The main Mach-O image has no LC_MAIN entry point.";
        report.findings.push_back(report.reason);
    } else if (!report.hasCodeSignature) {
        report.findings.push_back("The main image has no embedded code signature; preparation may be required.");
        if (report.state == CompatibilityState::Ready) {
            report.state = CompatibilityState::PreparationRequired;
        }
    }
    if (report.reason.empty()) {
        report.reason = report.state == CompatibilityState::Ready
            ? "The inspected image satisfies the profile's declared requirements."
            : "The image requires the preparation or compatibility steps declared by its profile.";
    }
    out = std::move(report);
    return core::Status::ok();
}

std::string CompatibilityReport::toMarkdown() const {
    std::ostringstream report;
    report << "# Mosaic Compatibility Report\n\n";
    report << "- **Bundle identifier:** `" << identity.bundleIdentifier << "`\n";
    report << "- **Executable:** `" << identity.executableName << "`\n";
    report << "- **Version:** `" << (identity.version.empty() ? "unknown" : identity.version) << "`\n";
    report << "- **Architecture:** " << architectureName(architecture) << "\n";
    report << "- **State:** " << compatibilityStateName(state) << "\n";
    report << "- **Execution preference:** " << executionPreferenceName(executionPreference) << "\n";
    if (!profileID.empty()) report << "- **Profile:** `" << profileID << "`\n";
    report << "\n## Reason\n\n" << reason << "\n\n";
    report << "## Findings\n\n";
    if (findings.empty()) report << "- None\n";
    for (const auto& finding : findings) report << "- " << finding << "\n";
    report << "\n## Linked frameworks and libraries\n\n";
    if (dependencies.empty()) report << "- None detected\n";
    for (const auto& dependency : dependencies) report << "- `" << dependency << "`\n";
    report << "\n## Dependency map\n\n";
    if (dependencyRecords.empty()) {
        report << "- None detected\n";
    } else {
        report << "| SDK | Category | Install name | Disposition | Resolved path |\n"
               << "| --- | --- | --- | --- | --- |\n";
        for (const auto& dependency : dependencyRecords) {
            report << "| `" << (dependency.sdk.empty() ? "-" : dependency.sdk) << "` | `"
                   << (dependency.category.empty() ? "-" : dependency.category) << "` | `"
                   << dependency.installName << "` | "
                   << dependencyDispositionName(dependency.disposition) << " | `"
                   << (dependency.resolvedPath.empty() ? "-" : dependency.resolvedPath)
                   << "` |\n";
            if (!dependency.reason.empty()) report << "  - " << dependency.reason << "\n";
        }
    }
    report << "\n## Swift runtime\n\n";
    report << "- Swift metadata/runtime detected: " << (swiftRuntime.usesSwift ? "yes" : "no") << "\n";
    report << "- SwiftUI detected: " << (swiftRuntime.usesSwiftUI ? "yes" : "no") << "\n";
    report << "- Swift concurrency detected: " << (swiftRuntime.usesConcurrency ? "yes" : "no") << "\n";
    report << "- Observation detected: " << (swiftRuntime.usesObservation ? "yes" : "no") << "\n";
    report << "- AppKit interop dependency: " << (swiftRuntime.usesAppKitInterop ? "yes" : "no") << "\n";
    report << "- Strict host-version gate required: "
           << (swiftRuntime.requiresStrictVersionGate ? "yes" : "no") << "\n";
    for (const auto& library : swiftRuntime.runtimeLibraries) {
        report << "  - runtime: `" << library << "`\n";
    }
    for (const auto& section : swiftRuntime.metadataSections) {
        report << "  - metadata: `" << section << "`\n";
    }
    for (const auto& framework : swiftRuntime.privateFrameworkDependencies) {
        report << "  - private dependency: `" << framework << "`\n";
    }
    report << "\n## Process semantics\n\n";
    report << "- Strategy: `" << processExecutionStrategyName(processSemantics.strategy) << "`\n";
    report << "- Broker virtualizable: " << (processSemantics.brokerVirtualizable ? "yes" : "no") << "\n";
    report << "- Likely fork/exec pattern: " << (processSemantics.forkExecPatternLikely ? "yes" : "no") << "\n";
    report << "- Requires guest address-space clone: " << (processSemantics.requiresAddressSpaceClone ? "yes" : "no") << "\n";
    report << "- Rationale: " << processSemantics.rationale << "\n";
    for (const auto& symbol : processSemantics.importedProcessSymbols) {
        report << "  - import: `" << symbol << "`\n";
    }
    report << "\n## Mach-O\n\n";
    report << "- LC_MAIN entry point: " << (hasEntryPoint ? "yes" : "no") << "\n";
    report << "- Embedded code signature: " << (hasCodeSignature ? "yes" : "no") << "\n";
    return report.str();
}

}  // namespace mosaic::compatibility
