/*
 * Mosaic — SDK compatibility shim registry.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: declarative mapping between simulated SDK components and their
 * native, Mosaic-owned or fallback implementation.
 * Changelog:
 * - 2026-08-27: initial category-aware registry and implementation states.
 */
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace mosaic::compatibility {

enum class ShimImplementation {
    NativeForwarded,
    MosaicReimplementation,
    CompatibilityFallback,
};

struct ShimDescriptor {
    std::string sdk;
    std::string category;
    std::string component;
    std::string runtimeInstallName;
    ShimImplementation implementation = ShimImplementation::CompatibilityFallback;
    std::string notes;
};

/// Resolves a guest SDK component to the implementation that can service it.
/// The registry is data-oriented so additional SDKs and categories can be
/// added without changing the dependency analyzer's decision tree.
class ShimRegistry {
public:
    ShimRegistry() = default;

    static ShimRegistry makeDefault();

    void registerShim(ShimDescriptor descriptor);
    const ShimDescriptor* resolve(std::string_view component) const;
    const std::vector<ShimDescriptor>& descriptors() const { return descriptors_; }

private:
    std::vector<ShimDescriptor> descriptors_;
};

const char* shimImplementationName(ShimImplementation implementation);

}  // namespace mosaic::compatibility
