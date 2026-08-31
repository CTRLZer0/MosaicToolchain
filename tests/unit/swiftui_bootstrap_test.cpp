/*
 * Mosaic — SwiftUI bootstrap policy contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/runtime/ApplicationRuntime.h>
#include <mosaic/runtime/SwiftUIBootstrap.h>

#include <iostream>

namespace {

int fail(const char* message) {
    std::cerr << "swiftui_bootstrap_test: " << message << '\n';
    return 1;
}

}  // namespace

int main() {
    using namespace mosaic;

    runtime::SwiftUIBootstrapPlanner planner;
    const auto registry = compatibility::ShimRegistry::makeBuiltIn();

    compatibility::SwiftRuntimeProfile plain;
    const auto plainPlan = planner.plan(plain, registry);
    if (!plainPlan.ready ||
        plainPlan.disposition != runtime::SwiftUIBootstrapDisposition::NotRequired ||
        plainPlan.presentation != runtime::SwiftUIPresentationBackend::None) {
        return fail("non-SwiftUI guest acquired SwiftUI-only backends");
    }

    compatibility::SwiftRuntimeProfile swiftUI;
    swiftUI.usesSwift = true;
    swiftUI.usesSwiftUI = true;
    swiftUI.requiresStrictVersionGate = true;
    const auto nativePlan = planner.plan(swiftUI, registry);
    if (!nativePlan.ready || !nativePlan.strictVersionGate ||
        nativePlan.disposition != runtime::SwiftUIBootstrapDisposition::NativeAugmentedFacade ||
        nativePlan.presentation != runtime::SwiftUIPresentationBackend::SharedMetalSurface ||
        nativePlan.scenes != runtime::SwiftUISceneBackend::WindowServerWorkspace ||
        nativePlan.input != runtime::SwiftUIInputBackend::SharedInputTransport ||
        nativePlan.lifecycle != runtime::SwiftUILifecycleBackend::ApplicationSessionManager) {
        return fail("SwiftUI guest did not reuse Mosaic's existing backend stack");
    }

    compatibility::CompatibilityReport report;
    report.swiftRuntime = swiftUI;
    runtime::ApplicationRuntime applicationRuntime;
    const auto runtimePlan = applicationRuntime.planSwiftUIBootstrap(report, registry);
    if (!runtimePlan.ready || runtimePlan.disposition != nativePlan.disposition ||
        runtimePlan.presentation != nativePlan.presentation ||
        runtimePlan.scenes != nativePlan.scenes || runtimePlan.input != nativePlan.input ||
        runtimePlan.lifecycle != nativePlan.lifecycle) {
        return fail("ApplicationRuntime SwiftUI planning drifted from the shared bootstrap planner");
    }

    const auto* swiftUIDescriptor = registry.resolve("SwiftUI");
    if (swiftUIDescriptor == nullptr ||
        swiftUIDescriptor->implementation != compatibility::ShimImplementation::NativeAugmented ||
        swiftUIDescriptor->runtimeInstallName != "@rpath/MSUI.framework/MSUI") {
        return fail("built-in registry no longer owns the MSUI facade route");
    }

    compatibility::ShimRegistry emptyRegistry;
    const auto noFacadePlan = planner.plan(swiftUI, emptyRegistry);
    if (noFacadePlan.ready || noFacadePlan.blockers.empty()) {
        return fail("SwiftUI bootstrap ignored a missing shared ShimRegistry route");
    }

    compatibility::ShimRegistry fallbackRegistry;
    fallbackRegistry.registerShim({
        "apple-ios", "ui", "SwiftUI", "@rpath/LegacySwiftUI.framework/LegacySwiftUI",
        compatibility::ShimImplementation::CompatibilityFallback,
        compatibility::ShimMaturity::Fallback,
        "test fallback"});
    if (planner.plan(swiftUI, fallbackRegistry).ready) {
        return fail("fallback SwiftUI route was treated as a native augmentation facade");
    }

    runtime::SwiftUIBootstrapCapabilities withoutMetal;
    withoutMetal.sharedMetalSurface = false;
    const auto missingMetalPlan = planner.plan(swiftUI, registry, withoutMetal);
    if (missingMetalPlan.ready || missingMetalPlan.blockers.empty() ||
        missingMetalPlan.disposition != runtime::SwiftUIBootstrapDisposition::Unsupported) {
        return fail("SwiftUI bootstrap did not fail closed without presentation transport");
    }

    compatibility::SwiftRuntimeProfile hybrid = swiftUI;
    hybrid.usesAppKitInterop = true;
    const auto hybridPlan = planner.plan(hybrid, registry);
    if (!hybridPlan.ready || !hybridPlan.appKitInterop ||
        hybridPlan.disposition != runtime::SwiftUIBootstrapDisposition::NativeAugmentedWithAppKit) {
        return fail("SwiftUI/AppKit hybrid did not reuse the AppKit compatibility route");
    }

    runtime::SwiftUIBootstrapCapabilities withoutAppKit;
    withoutAppKit.appKitCompatibility = false;
    if (planner.plan(hybrid, registry, withoutAppKit).ready) {
        return fail("SwiftUI/AppKit hybrid started without AppKitCompat");
    }

    compatibility::ShimRegistry noAppKit = registry;
    noAppKit.registerShim({
        "apple-ios", "appkit", "AppKit", "@rpath/M0.framework/M0",
        compatibility::ShimImplementation::CompatibilityFallback,
        compatibility::ShimMaturity::Fallback,
        "test fallback"});
    if (planner.plan(hybrid, noAppKit).ready) {
        return fail("SwiftUI/AppKit hybrid accepted a fallback-only AppKit route");
    }

    compatibility::SwiftRuntimeProfile privateSwiftUI = swiftUI;
    privateSwiftUI.privateFrameworkDependencies.push_back(
        "/System/Library/PrivateFrameworks/SwiftUIInternal.framework/SwiftUIInternal");
    const auto privatePlan = planner.plan(privateSwiftUI, registry);
    if (privatePlan.ready || privatePlan.blockers.empty()) {
        return fail("private SwiftUI implementation dependency was treated as portable API");
    }

    // Verified custom bridges must enter the same compatibilitySymbols_ table
    // used by the normal Mach-O resolver. Observations and recipes without a
    // callable trampoline must never fabricate raw addresses.
    runtime::ApplicationRuntime semanticRuntime;
    semanticRuntime.registerCompatibilitySymbol("bridge.swiftui.test", 0x1234u);
    compatibility::SemanticContractRegistry semanticRegistry;

    compatibility::SemanticContract verified;
    verified.key.kind = compatibility::SemanticTargetKind::SwiftUISymbol;
    verified.key.framework = "SwiftUI";
    verified.key.member = "_$s6Mosaic13VerifiedTestyyF";
    verified.strategy = compatibility::SemanticStrategy::CustomBridge;
    verified.trust = compatibility::SemanticTrust::BuiltIn;
    verified.origin = compatibility::SemanticOrigin::BuiltIn;
    verified.implementationId = "bridge.swiftui.test";
    if (!semanticRegistry.install(verified)) {
        return fail("could not install verified SwiftUI custom bridge contract");
    }

    compatibility::SemanticContract observed = verified;
    observed.key.member = "_$s6Mosaic12ObservedTestyyF";
    observed.strategy = compatibility::SemanticStrategy::NativeExact;
    observed.trust = compatibility::SemanticTrust::Observed;
    observed.origin = compatibility::SemanticOrigin::RuntimeTrace;
    observed.implementationId.clear();
    if (!semanticRegistry.install(observed)) {
        return fail("could not retain observed SwiftUI contract as evidence");
    }

    compatibility::SemanticContract recipe = verified;
    recipe.key.member = "_$s6Mosaic10RecipeTestyyF";
    recipe.strategy = compatibility::SemanticStrategy::Recipe;
    recipe.implementationId = "recipe.swiftui.test";
    if (!semanticRegistry.install(recipe)) {
        return fail("could not install verified SwiftUI recipe contract");
    }

    runtime::SwiftUISemanticConfiguration semanticConfiguration;
    const auto semanticStatus = semanticRuntime.configureSwiftUISemantics(
        semanticRegistry, &semanticConfiguration);
    if (!semanticStatus || semanticConfiguration.registeredSymbols != 1 ||
        semanticConfiguration.skippedUnverified != 1 ||
        semanticConfiguration.skippedUnsupported != 1) {
        return fail("SwiftUI semantic contracts did not preserve trust/strategy gates");
    }
    const auto bridged = semanticRuntime.compatibilitySymbolAddressFor(verified.key.member);
    if (!bridged.has_value() || *bridged != 0x1234u) {
        return fail("verified SwiftUI custom bridge did not reuse compatibilitySymbols_");
    }
    if (semanticRuntime.compatibilitySymbolAddressFor(observed.key.member).has_value() ||
        semanticRuntime.compatibilitySymbolAddressFor(recipe.key.member).has_value()) {
        return fail("unverified/recipe SwiftUI contracts fabricated resolver addresses");
    }

    std::cout << "swiftui bootstrap contracts: ok\n";
    return 0;
}
