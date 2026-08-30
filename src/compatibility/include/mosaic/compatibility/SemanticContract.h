/*
 * Mosaic — semantic compatibility contract model.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: declares executable compatibility contracts separately from ABI
 * discovery so a known calling convention is never mistaken for semantics.
 * Changelog:
 * - 2026-08-30 — expose deterministic snapshots for runtime provider reuse.
 * - 2026-08-30 — extend the shared registry to Swift runtime/SwiftUI targets.
 * - 2026-08-30 — initial trust-gated semantic contract registry.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace mosaic::compatibility {

enum class SemanticTargetKind : uint8_t {
    ObjectiveCInstanceMethod,
    ObjectiveCClassMethod,
    CFunction,
    Constant,
    SwiftRuntimeSymbol,
    SwiftUISymbol,
    SwiftMetadata,
};

enum class SemanticStrategy : uint8_t {
    Unsupported,
    NativeExact,
    NativeRenamed,
    Recipe,
    CustomBridge,
};

/// Trust is intentionally independent from confidence scores used by the
/// authoring UI. Only levels that prove semantics are executable.
enum class SemanticTrust : uint8_t {
    ABIOnly,
    Observed,
    HostExact,
    DifferentiallyVerified,
    BuiltIn,
};

enum class SemanticOrigin : uint8_t {
    BuiltIn,
    HostIntrospection,
    MacOracle,
    RuntimeTrace,
    SupportPack,
    UserAuthored,
};

enum class SemanticFailurePolicy : uint8_t {
    StructuredFault,
    DisableFeature,
};

struct SemanticContractKey {
    SemanticTargetKind kind = SemanticTargetKind::ObjectiveCInstanceMethod;
    std::string framework;
    std::string className;
    std::string member;

    bool operator==(const SemanticContractKey&) const noexcept = default;
};

struct SemanticContractKeyHash {
    size_t operator()(const SemanticContractKey& key) const noexcept;
};

struct SemanticContract {
    SemanticContractKey key;
    std::string abiEncoding;
    SemanticStrategy strategy = SemanticStrategy::Unsupported;
    SemanticTrust trust = SemanticTrust::ABIOnly;
    SemanticOrigin origin = SemanticOrigin::RuntimeTrace;
    SemanticFailurePolicy failurePolicy = SemanticFailurePolicy::StructuredFault;

    /// Native forwarding target. For NativeExact these may be empty, meaning
    /// use the guest framework/class/member unchanged. NativeRenamed requires
    /// a host member. hostFramework also lets non-Objective-C providers route
    /// through the same registry without inventing a second alias database.
    std::string hostFramework;
    std::string hostClassName;
    std::string hostMember;

    /// Stable identifier of verified recipe bytecode or a built-in bridge.
    std::string implementationId;

    /// Higher precedence wins. Source loaders assign deterministic values so
    /// lexical .mosaicpack layering remains reproducible.
    uint32_t precedence = 0;
    uint64_t evidenceCount = 0;

    bool executable() const noexcept;
};

class SemanticContractRegistry {
public:
    bool install(SemanticContract contract, std::string* error = nullptr);
    const SemanticContract* find(const SemanticContractKey& key) const noexcept;
    bool executable(const SemanticContractKey& key) const noexcept;

    /// Cold-path immutable copy in stable key order. Runtime providers use this
    /// rather than reaching into the registry's storage or inventing their own
    /// contract database.
    std::vector<SemanticContract> snapshot() const;

    void clear() noexcept;
    size_t size() const noexcept { return contracts_.size(); }

private:
    std::unordered_map<SemanticContractKey, SemanticContract, SemanticContractKeyHash> contracts_;
};

const char* semanticStrategyName(SemanticStrategy strategy) noexcept;
const char* semanticTrustName(SemanticTrust trust) noexcept;

}  // namespace mosaic::compatibility
