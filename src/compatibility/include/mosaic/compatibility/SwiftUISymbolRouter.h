/*
 * Mosaic — SwiftUI semantic symbol router.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: maps Swift runtime/SwiftUI symbol requests onto the shared semantic
 * contract registry introduced by Mosaic Compatibility Studio.
 * Changelog:
 * - 2026-08-30: initial trust-gated SwiftUI routing.
 */
#pragma once

#include <string>
#include <string_view>
#include <utility>

#include <mosaic/compatibility/SemanticContract.h>

namespace mosaic::compatibility {

enum class SwiftSymbolDomain : uint8_t {
    Runtime,
    SwiftUI,
    Metadata,
};

struct SwiftSymbolRequest {
    std::string framework;
    std::string symbol;
    SwiftSymbolDomain domain = SwiftSymbolDomain::SwiftUI;
};

struct SwiftSymbolRoute {
    bool matched = false;
    bool executable = false;
    SemanticStrategy strategy = SemanticStrategy::Unsupported;
    SemanticTrust trust = SemanticTrust::ABIOnly;
    SemanticFailurePolicy failurePolicy = SemanticFailurePolicy::StructuredFault;
    std::string targetFramework;
    std::string targetSymbol;
    std::string implementationId;
};

/// Produces a routing decision only; it deliberately does not call dlopen or
/// dlsym. ApplicationRuntime can therefore reuse its existing host-library,
/// guest-export and compatibility-symbol channels after this trust gate.
class SwiftUISymbolRouter {
public:
    SwiftUISymbolRouter() = default;
    explicit SwiftUISymbolRouter(SemanticContractRegistry registry)
        : registry_(std::move(registry)) {}

    void setRegistry(SemanticContractRegistry registry) { registry_ = std::move(registry); }
    const SemanticContractRegistry& registry() const noexcept { return registry_; }

    SwiftSymbolRoute route(const SwiftSymbolRequest& request) const;

    static SemanticTargetKind targetKind(SwiftSymbolDomain domain) noexcept;
    static bool looksSwiftMangled(std::string_view symbol) noexcept;

private:
    SemanticContractRegistry registry_;
};

}  // namespace mosaic::compatibility
