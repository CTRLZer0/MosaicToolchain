/*
 * Mosaic — architecture contract tests.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: contracts for profiles, shim resolution, providers and concurrency.
 * Changelog:
 * - 2026-08-27: cover categorized shims and bounded worker execution.
 */
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <atomic>
#include <string>
#include <vector>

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
    bool enableForProcess(pid_t) override { return prepared_; }
    mosaic::exec::JITCapabilities capabilities() override {
        mosaic::exec::JITCapabilities result;
        result.jitEnabled = kind_ == mosaic::exec::ProviderKind::DebugJIT && prepared_;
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
                                  "/System/Library/Frameworks/AppKit.framework/AppKit",
                                  "@rpath/Missing.dylib"},
                                 dependencyRecords)) &&
                dependencyRecords.size() == 4 &&
                dependencyRecords[0].disposition == compatibility::DependencyDisposition::Embedded &&
                dependencyRecords[1].disposition == compatibility::DependencyDisposition::NativeForwarded &&
                dependencyRecords[2].disposition == compatibility::DependencyDisposition::MosaicImplemented &&
                dependencyRecords[3].disposition == compatibility::DependencyDisposition::Missing,
            "dependency inspector classifies embedded, forwarded, implemented and missing inputs");
    require(dependencyRecords[1].sdk == "apple-ios" &&
                dependencyRecords[1].category == "system" &&
                dependencyRecords[2].category == "appkit",
            "dependency records retain SDK and shim category metadata");
    const auto shim = compatibility::ShimRegistry::makeDefault().resolve("OpenGL");
    require(shim != nullptr && shim->category == "graphics" &&
                shim->implementation == compatibility::ShimImplementation::MosaicReimplementation,
            "shim registry resolves simulated SDK components by category");
    const auto media = compatibility::ShimRegistry::makeDefault().resolve("CoreMediaIO");
    require(media != nullptr &&
                media->implementation == compatibility::ShimImplementation::CompatibilityFallback,
            "shim registry distinguishes fallback implementations from reimplementations");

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
    registry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::AOT, "AOT", true, false));
    registry.registerProvider(std::make_shared<TestProvider>(
        exec::ProviderKind::Interpreter, "Interpreter", true, true));
    const auto snapshots = registry.snapshots();
    require(snapshots.size() == 2 && !snapshots.front().prepared,
            "provider registry exposes preparation state without side effects");

    runtime::ExecutionPlanner planner;
    auto plan = planner.plan(compatibility::CompatibilityState::PreparationRequired,
                             compatibility::ExecutionPreference::Auto, snapshots);
    require(!plan.isReady() && plan.provider == exec::ProviderKind::AOT &&
                plan.requiresPreparation,
            "auto planner selects AOT and reports required preparation");

    plan = planner.plan(compatibility::CompatibilityState::Unsupported,
                        compatibility::ExecutionPreference::Auto, snapshots);
    require(!plan.isReady(), "planner refuses an unsupported compatibility report");

    runtime::ApplicationRuntime runtime;
    const auto runtimePlan = runtime.planExecution(report, registry);
    require(runtimePlan.provider == exec::ProviderKind::AOT &&
                runtimePlan.requiresPreparation,
            "application runtime exposes the shared execution planner");

    std::error_code error;
    std::filesystem::remove_all(root, error);
    std::cout << "mosaic architecture tests passed\n";
    return 0;
}
