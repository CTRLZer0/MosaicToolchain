/*
 * Mosaic — service compatibility contract registry.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: validates and deterministically layers service-routing contracts.
 * Changelog:
 * - 2026-08-30: enforce executable trust thresholds and reject ambiguous peers.
 * - 2026-08-30: initial service contract registry.
 */
#include <mosaic/compatibility/ServiceContract.h>

#include "TextValidation.h"

#include <algorithm>
#include <utility>

namespace mosaic::compatibility {
namespace {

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

bool sameDefinition(const ServiceContract& left,
                    const ServiceContract& right) noexcept {
    return left.strategy == right.strategy && left.trust == right.trust &&
           left.origin == right.origin && left.target == right.target;
}

bool validateContract(const ServiceContract& contract, std::string* error) noexcept {
    const auto fail = [error](const char* message) {
        if (error != nullptr) *error = message;
        return false;
    };

    if (static_cast<uint8_t>(contract.strategy) >
            static_cast<uint8_t>(ServiceStrategy::Provider) ||
        static_cast<uint8_t>(contract.trust) >
            static_cast<uint8_t>(SemanticTrust::BuiltIn) ||
        static_cast<uint8_t>(contract.origin) >
            static_cast<uint8_t>(SemanticOrigin::UserAuthored)) {
        return fail("service contract contains an unknown enum value");
    }
    if (!detail::isValidTextField(contract.serviceName,
                                  kServiceContractMaxTextBytes, false)) {
        return fail("service name is invalid");
    }

    switch (contract.strategy) {
        case ServiceStrategy::Unsupported:
            if (!contract.target.empty()) {
                return fail("unsupported service contract cannot have a target");
            }
            break;
        case ServiceStrategy::Alias:
        case ServiceStrategy::Provider:
            if (!detail::isValidTextField(contract.target,
                                          kServiceContractMaxTextBytes, false)) {
                return fail("service strategy requires a valid target");
            }
            if (contract.target == contract.serviceName) {
                return fail("alias/provider contract cannot target itself");
            }
            break;
        case ServiceStrategy::HostService:
            if (!detail::isValidTextField(contract.target,
                                          kServiceContractMaxTextBytes, false)) {
                return fail("host-service contract requires a valid target");
            }
            break;
    }
    return true;
}

}  // namespace

bool ServiceContract::wellFormed() const noexcept {
    return validateContract(*this, nullptr);
}

bool ServiceContract::executable() const noexcept {
    if (!wellFormed()) return false;
    const uint8_t rank = trustRank(trust);
    switch (strategy) {
        case ServiceStrategy::Unsupported:
            return rank >= trustRank(SemanticTrust::Observed);
        case ServiceStrategy::HostService:
            return rank >= trustRank(SemanticTrust::HostExact);
        case ServiceStrategy::Alias:
        case ServiceStrategy::Provider:
            return rank >= trustRank(SemanticTrust::DifferentiallyVerified);
    }
    return false;
}

bool ServiceContractRegistry::install(ServiceContract contract,
                                      std::string* error) {
    if (!validateContract(contract, error)) return false;

    const auto found = contracts_.find(contract.serviceName);
    if (found != contracts_.end()) {
        const uint8_t installedTrust = trustRank(found->second.trust);
        const uint8_t candidateTrust = trustRank(contract.trust);
        if (installedTrust > candidateTrust) {
            if (error != nullptr) {
                *error = "lower-trust service contract cannot replace stronger routing";
            }
            return false;
        }
        if (installedTrust == candidateTrust) {
            if (found->second.precedence > contract.precedence) {
                if (error != nullptr) {
                    *error = "lower-precedence service contract cannot replace installed routing";
                }
                return false;
            }
            if (found->second.precedence == contract.precedence) {
                if (sameDefinition(found->second, contract)) return true;
                if (error != nullptr) {
                    *error = "conflicting equal-trust/equal-precedence service contracts";
                }
                return false;
            }
        }
    }

    contracts_.insert_or_assign(contract.serviceName, std::move(contract));
    return true;
}

const ServiceContract* ServiceContractRegistry::find(
    std::string_view serviceName) const noexcept {
    const auto found = contracts_.find(std::string(serviceName));
    return found == contracts_.end() ? nullptr : &found->second;
}

std::vector<ServiceContract> ServiceContractRegistry::snapshot() const {
    std::vector<ServiceContract> result;
    result.reserve(contracts_.size());
    for (const auto& [name, contract] : contracts_) {
        (void)name;
        result.push_back(contract);
    }
    std::sort(result.begin(), result.end(), [](const auto& left, const auto& right) {
        return left.serviceName < right.serviceName;
    });
    return result;
}

void ServiceContractRegistry::clear() noexcept {
    contracts_.clear();
}

const char* serviceStrategyName(ServiceStrategy strategy) noexcept {
    switch (strategy) {
        case ServiceStrategy::Unsupported: return "unsupported";
        case ServiceStrategy::Alias: return "alias";
        case ServiceStrategy::HostService: return "host-service";
        case ServiceStrategy::Provider: return "provider";
    }
    return "unknown";
}

}  // namespace mosaic::compatibility
