/*
 * Mosaic — SwiftUI semantic symbol router.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: trust-gated Swift/SwiftUI routing over SemanticContractRegistry.
 * Changelog:
 * - 2026-08-30: initial native/translated SwiftUI route decisions.
 */
#include <mosaic/compatibility/SwiftUISymbolRouter.h>

#include <string_view>

namespace mosaic::compatibility {

SemanticTargetKind SwiftUISymbolRouter::targetKind(SwiftSymbolDomain domain) noexcept {
    switch (domain) {
        case SwiftSymbolDomain::Runtime: return SemanticTargetKind::SwiftRuntimeSymbol;
        case SwiftSymbolDomain::SwiftUI: return SemanticTargetKind::SwiftUISymbol;
        case SwiftSymbolDomain::Metadata: return SemanticTargetKind::SwiftMetadata;
    }
    return SemanticTargetKind::SwiftUISymbol;
}

bool SwiftUISymbolRouter::looksSwiftMangled(std::string_view symbol) noexcept {
    if (symbol.starts_with("_$s")) symbol.remove_prefix(1);
    return symbol.starts_with("$s") || symbol.starts_with("$S");
}

SwiftSymbolRoute SwiftUISymbolRouter::route(const SwiftSymbolRequest& request) const {
    SwiftSymbolRoute route;
    if (request.framework.empty() || request.symbol.empty()) return route;

    SemanticContractKey key;
    key.kind = targetKind(request.domain);
    key.framework = request.framework;
    key.member = request.symbol;

    const SemanticContract* contract = registry_.find(key);
    if (contract == nullptr) return route;

    route.matched = true;
    route.executable = contract->executable();
    route.strategy = contract->strategy;
    route.trust = contract->trust;
    route.failurePolicy = contract->failurePolicy;
    route.implementationId = contract->implementationId;

    if (!route.executable) return route;

    switch (contract->strategy) {
        case SemanticStrategy::NativeExact:
            route.targetFramework = contract->hostFramework.empty()
                ? request.framework : contract->hostFramework;
            route.targetSymbol = contract->hostMember.empty()
                ? request.symbol : contract->hostMember;
            break;
        case SemanticStrategy::NativeRenamed:
            route.targetFramework = contract->hostFramework.empty()
                ? request.framework : contract->hostFramework;
            route.targetSymbol = contract->hostMember;
            break;
        case SemanticStrategy::Recipe:
        case SemanticStrategy::CustomBridge:
        case SemanticStrategy::Unsupported:
            break;
    }
    return route;
}

}  // namespace mosaic::compatibility
