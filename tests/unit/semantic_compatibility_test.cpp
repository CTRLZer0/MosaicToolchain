/*
 * Mosaic — semantic compatibility engine contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: verifies trust ordering, SwiftUI routing and deterministic stateful
 * recipe behavior.
 * Changelog:
 * - 2026-08-30 — cover shared Swift runtime inspection and SwiftUI routing.
 * - 2026-08-30 — initial semantic registry and recipe VM contracts.
 */
#include <mosaic/compatibility/SemanticContract.h>
#include <mosaic/compatibility/SemanticRecipe.h>
#include <mosaic/compatibility/SwiftRuntimeInspector.h>
#include <mosaic/compatibility/SwiftUISymbolRouter.h>
#include <mosaic/loader/MachOLoader.h>

#include <array>
#include <iostream>
#include <string>

using namespace mosaic::compatibility;

namespace {

int fail(const char* message) {
    std::cerr << "semantic_compatibility_test: " << message << '\n';
    return 1;
}

SemanticContract makeContract(SemanticTrust trust,
                              SemanticStrategy strategy,
                              uint32_t precedence) {
    SemanticContract contract;
    contract.key.kind = SemanticTargetKind::ObjectiveCInstanceMethod;
    contract.key.framework = "AppKit";
    contract.key.className = "NSExample";
    contract.key.member = "value";
    contract.abiEncoding = "q@:";
    contract.strategy = strategy;
    contract.trust = trust;
    contract.origin = SemanticOrigin::RuntimeTrace;
    contract.precedence = precedence;
    if (strategy == SemanticStrategy::Recipe) contract.implementationId = "state.value.v1";
    return contract;
}

class StateHost final : public SemanticRecipeHost {
public:
    bool receiver(SemanticValue& out) override {
        out = SemanticValue::pointer(0x1234, true);
        return true;
    }

    bool argument(uint8_t index, SemanticValue& out) override {
        if (index != 0) return false;
        out = SemanticValue::signedInteger(42);
        return true;
    }

    bool loadState(uint32_t slot, SemanticValue& out) override {
        if (slot >= state_.size() || !present_[slot]) return false;
        out = state_[slot];
        return true;
    }

    bool storeState(uint32_t slot, const SemanticValue& value) override {
        if (slot >= state_.size()) return false;
        state_[slot] = value;
        present_[slot] = true;
        return true;
    }

    bool callSelector(uint32_t, std::span<const SemanticValue>, SemanticValue&) override {
        return false;
    }

    bool callFunction(uint32_t, std::span<const SemanticValue>, SemanticValue&) override {
        return false;
    }

    bool translateEnum(uint32_t, SemanticValue&) override {
        return false;
    }

private:
    std::array<SemanticValue, 8> state_{};
    std::array<bool, 8> present_{};
};

}  // namespace

int main() {
    SemanticContractRegistry registry;
    std::string error;

    auto observed = makeContract(SemanticTrust::Observed,
                                 SemanticStrategy::NativeExact, 1000);
    if (!registry.install(observed, &error)) return fail("could not install observed evidence");
    if (registry.executable(observed.key)) {
        return fail("Observed ABI/semantics became executable without verification");
    }

    auto verified = makeContract(SemanticTrust::DifferentiallyVerified,
                                 SemanticStrategy::Recipe, 1);
    verified.origin = SemanticOrigin::MacOracle;
    if (!registry.install(verified, &error)) {
        return fail("stronger verified contract did not replace observed evidence");
    }
    if (!registry.executable(verified.key)) return fail("verified recipe is not executable");

    auto noisyObservation = makeContract(SemanticTrust::Observed,
                                         SemanticStrategy::NativeExact, 500000);
    error.clear();
    if (registry.install(noisyObservation, &error)) {
        return fail("high-precedence observation replaced verified semantics");
    }
    const SemanticContract* retained = registry.find(verified.key);
    if (retained == nullptr || retained->trust != SemanticTrust::DifferentiallyVerified ||
        retained->strategy != SemanticStrategy::Recipe) {
        return fail("registry did not retain the stronger semantic contract");
    }

    auto builtIn = makeContract(SemanticTrust::BuiltIn,
                                SemanticStrategy::Recipe, 0);
    builtIn.origin = SemanticOrigin::BuiltIn;
    if (!registry.install(builtIn, &error)) return fail("built-in did not replace verified contract");
    auto attemptedDowngrade = makeContract(SemanticTrust::DifferentiallyVerified,
                                           SemanticStrategy::Recipe, UINT32_MAX);
    if (registry.install(attemptedDowngrade, &error)) {
        return fail("verified update silently downgraded a built-in contract");
    }

    mosaic::loader::ImageInfo swiftImage;
    swiftImage.dependencies = {
        "/usr/lib/swift/libswiftCore.dylib",
        "/usr/lib/swift/libswift_Concurrency.dylib",
        "/System/Library/Frameworks/SwiftUI.framework/SwiftUI",
        "/System/Library/Frameworks/AppKit.framework/AppKit",
    };
    mosaic::loader::SegmentInfo swiftSegment;
    swiftSegment.sections.push_back({"__swift5_types", "__TEXT", 0, 0, 0, 0, 0});
    swiftImage.segments.push_back(std::move(swiftSegment));
    const auto swiftProfile = SwiftRuntimeInspector{}.inspect(swiftImage);
    if (!swiftProfile.usesSwift || !swiftProfile.usesSwiftUI ||
        !swiftProfile.usesConcurrency || !swiftProfile.usesAppKitInterop ||
        !swiftProfile.requiresStrictVersionGate ||
        swiftProfile.runtimeLibraries.size() != 2 ||
        swiftProfile.metadataSections.size() != 1) {
        return fail("Swift runtime inspector did not classify shared Mach-O data correctly");
    }

    SemanticContractRegistry swiftRegistry;
    SemanticContract swiftExact;
    swiftExact.key.kind = SemanticTargetKind::SwiftUISymbol;
    swiftExact.key.framework = "SwiftUI";
    swiftExact.key.member = "_$s7SwiftUI4TextV";
    swiftExact.strategy = SemanticStrategy::NativeExact;
    swiftExact.trust = SemanticTrust::HostExact;
    swiftExact.origin = SemanticOrigin::HostIntrospection;
    if (!swiftRegistry.install(swiftExact, &error)) {
        return fail("verified SwiftUI symbol contract was rejected");
    }
    SwiftUISymbolRouter swiftRouter(swiftRegistry);
    const auto exactRoute = swiftRouter.route(
        {"SwiftUI", "_$s7SwiftUI4TextV", SwiftSymbolDomain::SwiftUI});
    if (!exactRoute.matched || !exactRoute.executable ||
        exactRoute.strategy != SemanticStrategy::NativeExact ||
        exactRoute.targetFramework != "SwiftUI" ||
        exactRoute.targetSymbol != "_$s7SwiftUI4TextV") {
        return fail("verified SwiftUI symbol did not reuse native exact routing");
    }

    SemanticContractRegistry renamedRegistry;
    SemanticContract renamed = swiftExact;
    renamed.strategy = SemanticStrategy::NativeRenamed;
    renamed.trust = SemanticTrust::DifferentiallyVerified;
    renamed.hostFramework = "SwiftUICore";
    renamed.hostMember = "_$s11SwiftUICore4TextV";
    if (!renamedRegistry.install(renamed, &error)) {
        return fail("verified renamed SwiftUI route was rejected");
    }
    const auto renamedRoute = SwiftUISymbolRouter(renamedRegistry).route(
        {"SwiftUI", "_$s7SwiftUI4TextV", SwiftSymbolDomain::SwiftUI});
    if (!renamedRoute.executable || renamedRoute.targetFramework != "SwiftUICore" ||
        renamedRoute.targetSymbol != "_$s11SwiftUICore4TextV") {
        return fail("SwiftUI renamed route did not preserve the shared semantic contract");
    }

    SemanticContractRegistry unverifiedRegistry;
    SemanticContract unverified = swiftExact;
    unverified.trust = SemanticTrust::Observed;
    unverified.origin = SemanticOrigin::RuntimeTrace;
    if (!unverifiedRegistry.install(unverified, &error)) {
        return fail("observed SwiftUI evidence could not be recorded");
    }
    const auto unverifiedRoute = SwiftUISymbolRouter(unverifiedRegistry).route(
        {"SwiftUI", "_$s7SwiftUI4TextV", SwiftSymbolDomain::SwiftUI});
    if (!unverifiedRoute.matched || unverifiedRoute.executable ||
        !unverifiedRoute.targetSymbol.empty()) {
        return fail("unverified SwiftUI evidence became executable");
    }

    SemanticRecipeProgram roundTrip;
    roundTrip.instructions = {
        {SemanticRecipeOpcode::PushArgument, 0, 0, 0, 0},
        {SemanticRecipeOpcode::StoreState, 0, 0, 3, 0},
        {SemanticRecipeOpcode::LoadState, 0, 0, 3, 0},
        {SemanticRecipeOpcode::ReturnTop, 0, 0, 0, 0},
    };
    if (!SemanticRecipeVM::verify(roundTrip)) return fail("valid state round-trip recipe rejected");

    StateHost host;
    const auto result = SemanticRecipeVM::execute(roundTrip, host);
    int64_t returned = 0;
    if (result.status != SemanticRecipeStatus::Success ||
        !result.value.asSignedInteger(returned) || returned != 42) {
        return fail("state round-trip recipe did not preserve argument semantics");
    }

    SemanticRecipeProgram missingState;
    missingState.instructions = {
        {SemanticRecipeOpcode::LoadState, 0, 0, 7, 0},
        {SemanticRecipeOpcode::ReturnTop, 0, 0, 0, 0},
    };
    StateHost emptyHost;
    const auto missingResult = SemanticRecipeVM::execute(missingState, emptyHost);
    if (missingResult.status != SemanticRecipeStatus::HostFailure) {
        return fail("missing state was fabricated instead of becoming a semantic failure");
    }

    SemanticRecipeProgram unterminated;
    unterminated.instructions = {
        {SemanticRecipeOpcode::PushNull, 0, 0, 0, 0},
    };
    if (SemanticRecipeVM::verify(unterminated)) {
        return fail("unterminated recipe passed verification");
    }

    std::cout << "semantic compatibility contracts: ok\n";
    return 0;
}
