/*
 * Mosaic — SDK compatibility shim registry.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: declarative mapping between simulated SDK components and their
 * native, augmented, Mosaic-owned or fallback implementation.
 * Changelog:
 * - 2026-08-28: add allocation-free hashed component/install-name lookup.
 * - 2026-08-28: split routing strategy from maturity and add install-name lookup.
 * - 2026-08-27: initial category-aware registry and implementation states.
 */
#pragma once

#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace mosaic::compatibility {

/// Describes how Mosaic satisfies a guest SDK component.
///
/// NativeAugmented is intentionally distinct from MosaicReimplementation: the
/// former keeps the host framework as the source of truth and only fills gaps,
/// while the latter owns the guest-facing behavior itself.
enum class ShimImplementation {
    NativeForwarded,
    NativeAugmented,
    MosaicReimplementation,
    CompatibilityFallback,
};

/// Describes how much behavior a registered surface currently guarantees.
/// This is orthogonal to the routing strategy above: a native re-export may
/// still contain stub-only desktop APIs, while a Mosaic implementation can be
/// a functional subset without pretending to be complete.
enum class ShimMaturity {
    Implemented,
    FunctionalSubset,
    Fallback,
    StubOnly,
};

struct ShimDescriptor {
    std::string sdk;
    std::string category;
    std::string component;
    std::string runtimeInstallName;
    ShimImplementation implementation = ShimImplementation::CompatibilityFallback;
    ShimMaturity maturity = ShimMaturity::Fallback;
    std::string notes;
};

struct ShimStringHash {
    using is_transparent = void;

    size_t operator()(std::string_view value) const noexcept {
        return std::hash<std::string_view>{}(value);
    }

    size_t operator()(const std::string& value) const noexcept {
        return (*this)(std::string_view(value));
    }
};

/// Resolves guest SDK components and install names to their compatibility
/// providers. Policy is data-driven so mobile-host Mach-O mechanics never need
/// app- or framework-specific routing branches.
class ShimRegistry {
public:
    ShimRegistry() = default;

    static ShimRegistry makeDefault();

    void registerShim(ShimDescriptor descriptor);
    const ShimDescriptor* resolve(std::string_view component) const;
    const ShimDescriptor* resolveInstallName(std::string_view installName) const;

    /// Returns the provider install name when Mosaic must redirect the guest.
    /// Pure native forwarding deliberately returns std::nullopt so callers can
    /// apply generic platform canonicalization without embedding SDK policy.
    std::optional<std::string> replacementForInstallName(std::string_view installName) const;

    const std::vector<ShimDescriptor>& descriptors() const { return descriptors_; }

private:
    std::vector<ShimDescriptor> descriptors_;
    std::unordered_map<std::string, size_t, ShimStringHash, std::equal_to<>> componentIndex_;
};

const char* shimImplementationName(ShimImplementation implementation);
const char* shimMaturityName(ShimMaturity maturity);

}  // namespace mosaic::compatibility
