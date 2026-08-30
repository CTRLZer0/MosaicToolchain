/*
 * Mosaic — semantic compatibility contract registry.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: validates and layers trust-gated compatibility contracts.
 * Changelog:
 * - 2026-08-30 — share contracts with Swift/SwiftUI symbol routing.
 * - 2026-08-30 — reject conflicting equal-trust/equal-precedence semantics.
 * - 2026-08-30 — prevent lower-trust evidence from replacing verified contracts.
 * - 2026-08-30 — initial deterministic registry implementation.
 */
#include <mosaic/compatibility/SemanticContract.h>

#include <functional>
#include <utility>

namespace mosaic::compatibility {
namespace {

void hashCombine(size_t& seed, size_t value) noexcept {
    seed ^= value + static_cast<size_t>(0x9e3779b97f4a7c15ULL) + (seed << 6U) + (seed >> 2U);
}

bool classRequired(SemanticTargetKind kind) noexcept {
    return kind == SemanticTargetKind::ObjectiveCInstanceMethod ||
           kind == SemanticTargetKind::ObjectiveCClassMethod;
}

bool abiEncodingRequired(SemanticTargetKind kind) noexcept {
    // Swift's mangled symbol/metadata identity is itself part of the ABI
    // contract. Requiring an Objective-C-style encoding here would duplicate
    // information and encourage fabricated signatures.
    return kind == SemanticTargetKind::ObjectiveCInstanceMethod ||
           kind == SemanticTargetKind::ObjectiveCClassMethod ||
           kind == SemanticTargetKind::CFunction;
}

uint8_t trustRank(SemanticTrust trust) noexcept {
    switch (trust) {
        case SemanticTrust::ABIOnly: return 0;
        case SemanticTrust::Observed: return 1;
        case SemanticTrust::HostExact: return 2;
        case SemanticTrust::DifferentiallyVerified: return 3;
        case SemanticTrust::BuiltIn: return 4;
    }
    return 0;
}

bool sameDefinition(const SemanticContract& left,
                    const SemanticContract& right) noexcept {
    return left.abiEncoding == right.abiEncoding &&
           left.strategy == right.strategy &&
           left.trust == right.trust &&
           left.origin == right.origin &&
           left.failurePolicy == right.failurePolicy &&
           left.hostFramework == right.hostFramework &&
           left.hostClassName == right.hostClassName &&
           left.hostMember == right.hostMember &&
           left.implementationId == right.implementationId;
}

bool validateContract(const SemanticContract& contract, std::string* error) {
    const auto fail = [error](const char* message) {
        if (error != nullptr) *error = message;
        return false;
    };

    if (contract.key.framework.empty()) return fail("framework is required");
    if (contract.key.member.empty()) return fail("member is required");
    if (classRequired(contract.key.kind) && contract.key.className.empty()) {
        return fail("Objective-C contracts require a class name");
    }
    if (abiEncodingRequired(contract.key.kind) && contract.abiEncoding.empty()) {
        return fail("callable Objective-C/C contracts require an ABI encoding");
    }

    switch (contract.strategy) {
        case SemanticStrategy::Unsupported:
        case SemanticStrategy::NativeExact:
            break;
        case SemanticStrategy::NativeRenamed:
            if (contract.hostMember.empty()) return fail("renamed native contract requires host member");
            break;
        case SemanticStrategy::Recipe:
        case SemanticStrategy::CustomBridge:
            if (contract.implementationId.empty()) return fail("semantic implementation id is required");
            break;
    }

    if (contract.failurePolicy == SemanticFailurePolicy::DisableFeature &&
        contract.strategy != SemanticStrategy::Unsupported) {
        return fail("DisableFeature is only valid for unsupported optional surfaces");
    }
    return true;
}

}  // namespace

size_t SemanticContractKeyHash::operator()(const SemanticContractKey& key) const noexcept {
    size_t seed = std::hash<uint8_t>{}(static_cast<uint8_t>(key.kind));
    hashCombine(seed, std::hash<std::string>{}(key.framework));
    hashCombine(seed, std::hash<std::string>{}(key.className));
    hashCombine(seed, std::hash<std::string>{}(key.member));
    return seed;
}

bool SemanticContract::executable() const noexcept {
    if (strategy == SemanticStrategy::Unsupported || trust == SemanticTrust::ABIOnly ||
        trust == SemanticTrust::Observed) {
        return false;
    }
    if (strategy == SemanticStrategy::NativeExact) {
        return trust == SemanticTrust::HostExact ||
               trust == SemanticTrust::DifferentiallyVerified ||
               trust == SemanticTrust::BuiltIn;
    }
    return trust == SemanticTrust::DifferentiallyVerified || trust == SemanticTrust::BuiltIn;
}

bool SemanticContractRegistry::install(SemanticContract contract, std::string* error) {
    if (!validateContract(contract, error)) return false;

    auto found = contracts_.find(contract.key);
    if (found != contracts_.end()) {
        const uint8_t installedTrust = trustRank(found->second.trust);
        const uint8_t candidateTrust = trustRank(contract.trust);
        if (installedTrust > candidateTrust) {
            if (error != nullptr) {
                *error = "lower-trust contract cannot replace stronger installed semantics";
            }
            return false;
        }
        if (installedTrust == candidateTrust) {
            if (found->second.precedence > contract.precedence) {
                if (error != nullptr) {
                    *error = "lower-precedence contract cannot replace equal-trust installed contract";
                }
                return false;
            }
            if (found->second.precedence == contract.precedence &&
                !sameDefinition(found->second, contract)) {
                if (error != nullptr) {
                    *error = "conflicting equal-trust/equal-precedence semantic contracts";
                }
                return false;
            }
        }
    }

    contracts_.insert_or_assign(contract.key, std::move(contract));
    return true;
}

const SemanticContract* SemanticContractRegistry::find(const SemanticContractKey& key) const noexcept {
    const auto found = contracts_.find(key);
    return found == contracts_.end() ? nullptr : &found->second;
}

bool SemanticContractRegistry::executable(const SemanticContractKey& key) const noexcept {
    const SemanticContract* contract = find(key);
    return contract != nullptr && contract->executable();
}

void SemanticContractRegistry::clear() noexcept {
    contracts_.clear();
}

const char* semanticStrategyName(SemanticStrategy strategy) noexcept {
    switch (strategy) {
        case SemanticStrategy::Unsupported: return "unsupported";
        case SemanticStrategy::NativeExact: return "native-exact";
        case SemanticStrategy::NativeRenamed: return "native-renamed";
        case SemanticStrategy::Recipe: return "recipe";
        case SemanticStrategy::CustomBridge: return "custom-bridge";
    }
    return "unknown";
}

const char* semanticTrustName(SemanticTrust trust) noexcept {
    switch (trust) {
        case SemanticTrust::ABIOnly: return "abi-only";
        case SemanticTrust::Observed: return "observed";
        case SemanticTrust::HostExact: return "host-exact";
        case SemanticTrust::DifferentiallyVerified: return "differentially-verified";
        case SemanticTrust::BuiltIn: return "built-in";
    }
    return "unknown";
}

}  // namespace mosaic::compatibility
