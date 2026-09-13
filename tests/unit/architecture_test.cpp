/*
 * Mosaic — architecture contract tests.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: contracts for profiles, shim resolution, providers and concurrency.
 * Changelog:
 * - 2026-08-30: enforce SwiftUI native augmentation through the shared shim registry.
 * - 2026-08-30: enforce fail-closed WebGPU routing until the generated facade is enabled.
 * - 2026-09-11: keep AOT-only policy scoped to iOS/iPadOS; desktop uses native/DBT execution.
 * - 2026-08-28: enforce AOT-only product execution planning on mobile.
 * - 2026-08-28: cover native augmentation, shim maturity and install-name routing.
 * - 2026-08-27: cover categorized shims and bounded worker execution.
 */
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <atomic>
#include <cstdlib>
#include <string>
#include <vector>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#include <unistd.h>

#include <mosaic/compatibility/CompatibilityAnalyzer.h>
#include <mosaic/compatibility/CompatibilityProfile.h>
#include <mosaic/compatibility/DependencyInspector.h>
#include <mosaic/compatibility/ShimRegistry.h>
#include <mosaic/core/WorkGroup.h>
#include <mosaic/exec/ProviderRegistry.h>
#include <mosaic/runtime/ApplicationRuntime.h>
#include <mosaic/runtime/ExecutionPlanner.h>

#include "TestSupport.h"

namespace {

class TestProvider final : public mosaic::exec::ExecutionProvider {
public:
    TestProvider(mosaic::exec::ProviderKind kind, std::string name, bool available,
                 bool prepared)
        : kind_(kind), name_(std::move(name)), available_(available), prepared_(prepared) {}

    mosaic::exec::ProviderKind kind() const override { return kind_; }
    std::string_view name() const override { return name_; }
    bool isPrepared() const override { return prepared_; }
    bool isAvailable() override { return available_; }
    bool prepare() override {
        prepared_ = available_;
        return prepared_;
    }
    bool enableForProcess(mosaic::platform::ProcessId) override { return prepared_; }
    mosaic::exec::JITCapabilities capabilities() override {
        mosaic::exec::JITCapabilities result;
        result.jitEnabled = kind_ == mosaic::exec::ProviderKind::DebugJIT && prepared_;
        result.fileBackedExec = kind_ == mosaic::exec::ProviderKind::AOT && prepared_;
        return result;
    }

private:
    mosaic::exec::ProviderKind kind_;
    std::string name_;
    bool available_;
    bool prepared_;
};

}  // namespace

int main() {
    using namespace mosaic;

    const auto root = std::filesystem::temp_directory_path() /
        ("mosaic-compat-test-" + std::to_string(getpid()));
    std::filesystem::create_directories(root);
    const auto profilePath = root / "generic.profile";
    {
        std::ofstream profile(profilePath);
        profile << "id=generic-app\n"
                   "bundle_identifier=com.example.app\n"
                   "executable=Example\n"
                   "state=preparation_required\n"
                   "provider=aot\n"
                   "framework=AppKit\n"
                   "flag=window-server\n";
    }

    compatibility::CompatibilityDatabase database;
    require(static_cast<bool>(database.loadDirectory(root.string())),
            "compatibility database loads profile packs");
    const auto profile = database.resolve({"com.example.app", "Example", "1.0"});
    require(profile.has_value(), "profile resolves by declarative identity");
    require(profile->state == compatibility::CompatibilityState::PreparationRequired,
            "profile state is data-driven");
    require(profile->requiredFrameworks.size() == 1 &&
                profile->requiredFrameworks.front() == "AppKit",
            "profile preserves repeated framework requirements");

    compatibility::CompatibilityAnalyzer analyzer(&database);
    compatibility::CompatibilityReport report;
    // The analyzer's report formatter is independent from the actual bundle;
    // exercise it with the resolved profile to keep the test host portable.
    report.identity = profile->match;
    report.state = profile->state;
    report.executionPreference = profile->executionPreference;
    report.reason = "test report";
    report.findings.push_back("declarative profile selected");
    require(report.toMarkdown().find("# Mosaic Compatibility Report") != std::string::npos,
            "compatibility report exports human-readable Markdown");

    std::filesystem::create_directories(root / "Contents" / "Frameworks" / "Widget.framework");
    std::ofstream(root / "Contents" / "Frameworks" / "Widget.framework" / "Widget") << "fixture";
    compatibility::DependencyInspector dependencyInspector;
    std::vector<compatibility::DependencyRecord> dependencyRecords;
    require(static_cast<bool>(dependencyInspector.inspect(
                                 root.string(),
                                 {"@rpath/Widget.framework/Widget",
                                  "/System/Library/Frameworks/Foundation.framework/Foundation",
                                  "/System/Library/Frameworks/QuartzCore.framework/QuartzCore",
                                  "/System/Library/Frameworks/AppKit.framework/AppKit",
                                  "/System/Library/Frameworks/CoreMediaIO.framework/CoreMediaIO",
                                  "@rpath/Missing.dylib"},
                                 dependencyRecords)) &&
                dependencyRecords.size() == 6 &&
                dependencyRecords[0].disposition == compatibility::DependencyDisposition::Embedded &&
                dependencyRecords[1].disposition == compatibility::DependencyDisposition::NativeAugmented &&
                dependencyRecords[2].disposition == compatibility::DependencyDisposition::NativeForwarded &&
                dependencyRecords[3].disposition == compatibility::DependencyDisposition::MosaicImplemented &&
                dependencyRecords[4].disposition == compatibility::DependencyDisposition::CompatibilityFallback &&
                dependencyRecords[5].disposition == compatibility::DependencyDisposition::Missing,
            "dependency inspector separates embedded, augmented, forwarded, implemented, fallback and missing inputs");
    require(dependencyRecords[1].sdk == "apple-ios" &&
                dependencyRecords[1].category == "foundation" &&
                dependencyRecords[1].implementation == compatibility::ShimImplementation::NativeAugmented &&
                dependencyRecords[1].maturity == compatibility::ShimMaturity::FunctionalSubset &&
                dependencyRecords[3].category == "appkit" &&
                dependencyRecords[4].maturity == compatibility::ShimMaturity::StubOnly,
            "dependency records retain routing strategy and maturity metadata");

    const auto registryPolicy = compatibility::ShimRegistry::makeDefault();
    const auto* videoToolbox = registryPolicy.resolve("VideoToolbox");
    require(videoToolbox != nullptr &&
                videoToolbox->implementation == compatibility::ShimImplementation::NativeAugmented &&
                videoToolbox->runtimeInstallName == "@rpath/MVT.framework/MVT",
            "VideoToolbox keeps native codecs behind the desktop-registration facade");
    const auto openCLReplacement = registryPolicy.replacementForInstallName(
        "/System/Library/Frameworks/OpenCL.framework/Versions/A/OpenCL");
    require(openCLReplacement.has_value() && *openCLReplacement == "@rpath/MCL.framework/MCL",
            "OpenCL routes to the ICD loader so clients can detect absent compute devices");
    for (const auto installName : {"/usr/lib/libcurl.4.dylib", "/usr/lib/libcurl.dylib"}) {
        const auto replacement = registryPolicy.replacementForInstallName(installName);
        require(replacement.has_value() && *replacement == "@rpath/MCu.framework/MCu",
                "libcurl routes to the packaged upstream iOS provider");
    }
    const auto shim = registryPolicy.resolve("OpenGL");
    require(shim != nullptr && shim->category == "graphics" &&
                shim->implementation == compatibility::ShimImplementation::MosaicReimplementation &&
                shim->maturity == compatibility::ShimMaturity::FunctionalSubset,
            "shim registry resolves simulated SDK components by category and maturity");
    const auto swiftUI = registryPolicy.resolve("SwiftUI");
    require(swiftUI != nullptr && swiftUI->category == "ui" &&
                swiftUI->implementation == compatibility::ShimImplementation::NativeAugmented &&
                swiftUI->maturity == compatibility::ShimMaturity::FunctionalSubset,
            "SwiftUI uses the shared native-augmentation policy instead of a parallel router");
    const auto swiftUIReplacement = registryPolicy.replacementForInstallName(
        "/System/Library/Frameworks/SwiftUI.framework/SwiftUI");
    require(swiftUIReplacement.has_value() &&
                *swiftUIReplacement == "@rpath/MSUI.framework/MSUI",
            "mobile Mach-O routing redirects SwiftUI through the reusable augmentation facade");
    const auto media = registryPolicy.resolve("CoreMediaIO");
    require(media != nullptr &&
                media->implementation == compatibility::ShimImplementation::CompatibilityFallback &&
                media->maturity == compatibility::ShimMaturity::StubOnly,
            "shim registry identifies loader-only typed stub surfaces");
    const auto coreGraphics = registryPolicy.resolveInstallName(
        "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics");
    require(coreGraphics != nullptr &&
                coreGraphics->implementation == compatibility::ShimImplementation::NativeAugmented,
            "install-name resolution normalizes versioned macOS framework paths");
    const auto coreGraphicsReplacement = registryPolicy.replacementForInstallName(
        "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics");
    require(coreGraphicsReplacement.has_value() &&
                *coreGraphicsReplacement == "@rpath/MT.framework/MT",
            "shim registry owns augmented framework redirection policy");
    const auto systemReplacement = registryPolicy.replacementForInstallName(
        "/usr/lib/libSystem.B.dylib");
    require(systemReplacement.has_value() && *systemReplacement == "@rpath/MSys.framework/MSys",
            "shim registry owns dylib redirection policy");
    require(!registryPolicy.replacementForInstallName(
                "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore").has_value(),
            "pure native forwarding remains a generic loader canonicalization concern");

    unsetenv("MOSAIC_WEBGPU_FACADE_READY");
    require(!registryPolicy.replacementForInstallName(
                "/System/Library/Frameworks/WebGPU.framework/WebGPU").has_value(),
            "WebGPU routing fails closed while the generated facade is unavailable");
    setenv("MOSAIC_WEBGPU_FACADE_READY", "1", 1);
    const auto webGPUReplacement = registryPolicy.replacementForInstallName(
        "/System/Library/Frameworks/WebGPU.framework/WebGPU");
    require(webGPUReplacement.has_value() && *webGPUReplacement == "@rpath/MWG.framework/MWG",
            "verified WebGPU facade enables deterministic MWG routing");
    unsetenv("MOSAIC_WEBGPU_FACADE_READY");

    std::atomic<size_t> completedJobs = 0;
    core::WorkGroup workers(3);
    for (size_t index = 0; index < 32; ++index) {
        require(workers.submit([&completedJobs] { ++completedJobs; }),
                "work group accepts jobs while running");
    }
    workers.wait();
    require(completedJobs == 32, "work group completes concurrent jobs before returning");
    (void)analyzer;

    exec::ProviderRegistry registry;
#if defined(__APPLE__) && TARGET_OS_IOS && !TARGET_OS_MACCATALYST
    registry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::AOT, "AOT", true, false));
#else
    registry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::Native, "Native", true, false));
#endif
    registry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::Interpreter, "Interpreter", true, true));
    registry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::DebugJIT, "Debug JIT", true, true));
    const auto snapshots = registry.snapshots();
    require(snapshots.size() == 3 && !snapshots.front().prepared,
            "provider registry exposes preparation state without side effects");

    runtime::ExecutionPlanner planner;
    auto plan = planner.plan(compatibility::CompatibilityState::PreparationRequired,
                             compatibility::ExecutionPreference::Auto, snapshots);
#if defined(__APPLE__) && TARGET_OS_IOS && !TARGET_OS_MACCATALYST
    require(!plan.isReady() && plan.provider == exec::ProviderKind::AOT &&
                plan.requiresPreparation && !plan.usesJIT,
            "iOS product planner selects AOT and reports required preparation");

    plan = planner.plan(compatibility::CompatibilityState::Ready,
                        compatibility::ExecutionPreference::DebugJIT, snapshots);
    require(plan.provider == exec::ProviderKind::AOT && plan.requiresPreparation &&
                !plan.usesJIT,
            "legacy DebugJIT preference cannot override the iOS AOT-only policy");
#else
    require(!plan.isReady() && plan.provider == exec::ProviderKind::Native &&
                plan.requiresPreparation && plan.usesJIT,
            "desktop planner selects the native execution provider");
#endif

    exec::ProviderRegistry unsupportedFallbackRegistry;
    unsupportedFallbackRegistry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::Interpreter, "Interpreter", true, true));
    unsupportedFallbackRegistry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::DebugJIT, "Debug JIT", true, true));
    plan = planner.plan(compatibility::CompatibilityState::Ready,
                        compatibility::ExecutionPreference::Auto,
                        unsupportedFallbackRegistry.snapshots());
    require(!plan.isReady() && plan.provider == exec::ProviderKind::Unknown,
            "product planner refuses unsupported interpreter/debug-JIT fallback");

    plan = planner.plan(compatibility::CompatibilityState::Unsupported,
                        compatibility::ExecutionPreference::Auto, snapshots);
    require(!plan.isReady(), "planner refuses an unsupported compatibility report");

    std::error_code error;
    std::filesystem::remove_all(root, error);
    std::cout << "mosaic architecture tests passed\n";
    return 0;
}
