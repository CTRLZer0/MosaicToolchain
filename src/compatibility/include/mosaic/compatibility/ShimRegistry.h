/*
 * Mosaic — SDK compatibility shim registry.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: declarative mapping between simulated SDK components and their
 * native, augmented, Mosaic-owned or fallback implementation.
 * Changelog:
 * - 2026-08-29: expose the built-in registry independently from hot-load overlays.
 * - 2026-08-28: return zero-copy install-name views while preserving optional-like API.
 * - 2026-08-28: add allocation-free hashed component/install-name lookup.
 * - 2026-08-28: split routing strategy from maturity and add install-name lookup.
 * - 2026-08-27: initial category-aware registry and implementation states.
 */
#pragma once

#include <cstddef>
#include <functional>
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

/// Nullable view of a registered runtime install name. It mirrors the
/// optional<string> operations already used by callers without allocating a
/// copy of the provider path on every load-command lookup.
class ResolvedInstallName {
public:
    ResolvedInstallName() noexcept = default;
    explicit ResolvedInstallName(const std::string* value) noexcept : value_(value) {}

    bool has_value() const noexcept { return value_ != nullptr; }
    explicit operator bool() const noexcept { return has_value(); }
    const std::string* operator->() const noexcept { return value_; }
    const std::string& operator*() const noexcept { return *value_; }

private:
    const std::string* value_ = nullptr;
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

    /// Compiled baseline only. Authoring tools use this to inspect the exact
    /// legacy shim surface without accidentally folding installed overrides
    /// back into a new support pack.
    static ShimRegistry makeBuiltIn();

    /// Runtime view: compiled baseline plus validated hot-load overlays.
    static ShimRegistry makeDefault();

    void registerShim(ShimDescriptor descriptor);
    const ShimDescriptor* resolve(std::string_view component) const;

    /// Resolves either an SDK component (CoreServices) or the runtime provider
    /// identity used after guest rewriting (MJ). This keeps dependency tooling
    /// independent from hard-coded provider tables.
    const ShimDescriptor* resolveProvider(std::string_view provider) const;
    const ShimDescriptor* resolveInstallName(std::string_view installName) const;

    /// Returns a non-owning provider install-name view when Mosaic must redirect
    /// the guest. Pure native forwarding returns an empty view so callers can
    /// apply generic platform canonicalization without embedding SDK policy.
    ResolvedInstallName replacementForInstallName(std::string_view installName) const;

    const std::vector<ShimDescriptor>& descriptors() const { return descriptors_; }

private:
    void rebuildProviderIndex();

    std::vector<ShimDescriptor> descriptors_;
    std::unordered_map<std::string, size_t, ShimStringHash, std::equal_to<>> componentIndex_;
    std::unordered_map<std::string, size_t, ShimStringHash, std::equal_to<>> providerIndex_;
};

/// Returns the canonical provider identity encoded by a runtime install name.
/// Examples: @rpath/MJ.framework/MJ -> MJ, /usr/lib/libSystem.B.dylib -> libSystem.B.
std::string_view shimRuntimeProviderName(std::string_view installName) noexcept;

const char* shimImplementationName(ShimImplementation implementation);
const char* shimMaturityName(ShimMaturity maturity);

}  // namespace mosaic::compatibility
