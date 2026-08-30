/*
 * Mosaic — SwiftUI bootstrap policy contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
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

    compatibility::SwiftRuntimeProfile plain;
    const auto plainPlan = planner.plan(plain);
    if (!plainPlan.ready ||
        plainPlan.disposition != runtime::SwiftUIBootstrapDisposition::NotRequired ||
        plainPlan.presentation != runtime::SwiftUIPresentationBackend::None) {
        return fail("non-SwiftUI guest acquired SwiftUI-only backends");
    }

    compatibility::SwiftRuntimeProfile swiftUI;
    swiftUI.usesSwift = true;
    swiftUI.usesSwiftUI = true;
    swiftUI.requiresStrictVersionGate = true;
    const auto nativePlan = planner.plan(swiftUI);
    if (!nativePlan.ready || !nativePlan.strictVersionGate ||
        nativePlan.disposition != runtime::SwiftUIBootstrapDisposition::NativeAugmentedFacade ||
        nativePlan.presentation != runtime::SwiftUIPresentationBackend::SharedMetalSurface ||
        nativePlan.scenes != runtime::SwiftUISceneBackend::WindowServerWorkspace ||
        nativePlan.input != runtime::SwiftUIInputBackend::SharedInputTransport ||
        nativePlan.lifecycle != runtime::SwiftUILifecycleBackend::ApplicationSessionManager) {
        return fail("SwiftUI guest did not reuse Mosaic's existing backend stack");
    }

    runtime::SwiftUIBootstrapCapabilities withoutMetal;
    withoutMetal.sharedMetalSurface = false;
    const auto missingMetalPlan = planner.plan(swiftUI, withoutMetal);
    if (missingMetalPlan.ready || missingMetalPlan.blockers.empty() ||
        missingMetalPlan.disposition != runtime::SwiftUIBootstrapDisposition::Unsupported) {
        return fail("SwiftUI bootstrap did not fail closed without presentation transport");
    }

    compatibility::SwiftRuntimeProfile hybrid = swiftUI;
    hybrid.usesAppKitInterop = true;
    const auto hybridPlan = planner.plan(hybrid);
    if (!hybridPlan.ready || !hybridPlan.appKitInterop ||
        hybridPlan.disposition != runtime::SwiftUIBootstrapDisposition::NativeAugmentedWithAppKit) {
        return fail("SwiftUI/AppKit hybrid did not reuse the AppKit compatibility route");
    }

    runtime::SwiftUIBootstrapCapabilities withoutAppKit;
    withoutAppKit.appKitCompatibility = false;
    if (planner.plan(hybrid, withoutAppKit).ready) {
        return fail("SwiftUI/AppKit hybrid started without AppKitCompat");
    }

    compatibility::SwiftRuntimeProfile privateSwiftUI = swiftUI;
    privateSwiftUI.privateFrameworkDependencies.push_back(
        "/System/Library/PrivateFrameworks/SwiftUIInternal.framework/SwiftUIInternal");
    const auto privatePlan = planner.plan(privateSwiftUI);
    if (privatePlan.ready || privatePlan.blockers.empty()) {
        return fail("private SwiftUI implementation dependency was treated as portable API");
    }

    std::cout << "swiftui bootstrap contracts: ok\n";
    return 0;
}
