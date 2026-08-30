/*
 * Mosaic — service compatibility contract model.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: trust-gated contracts for virtual bootstrap/XPC service routing.
 * Changelog:
 * - 2026-08-30: complete deterministic trust-gated service contract registry.
 * - 2026-08-30: initial service contract registry.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <mosaic/compatibility/SemanticContract.h>

namespace mosaic::compatibility {

inline constexpr size_t kServiceContractMaxTextBytes = 64 * 1024;

enum class ServiceStrategy : uint8_t {
    Unsupported,
    Alias,
    HostService,
    Provider,
};

/// Describes how one macOS bootstrap/XPC name is resolved. Contracts contain
/// only names and stable provider IDs: executable code, Mach rights and XPC
/// endpoints remain owned by Mosaic runtime providers.
struct ServiceContract {
    std::string serviceName;
    ServiceStrategy strategy = ServiceStrategy::Unsupported;
    SemanticTrust trust = SemanticTrust::ABIOnly;
    SemanticOrigin origin = SemanticOrigin::RuntimeTrace;
    std::string target;
    uint32_t precedence = 0;

    bool wellFormed() const noexcept;

    /// A contract can be structurally valid without being safe to execute.
    /// Host forwarding requires verified host semantics; alias/provider routing
    /// requires stronger differential/built-in proof. Unsupported contracts are
    /// executable as a fail-closed policy once backed by observed evidence.
    bool executable() const noexcept;
};

class ServiceContractRegistry {
public:
    bool install(ServiceContract contract, std::string* error = nullptr);
    const ServiceContract* find(std::string_view serviceName) const noexcept;
    std::vector<ServiceContract> snapshot() const;
    void clear() noexcept;
    size_t size() const noexcept { return contracts_.size(); }

private:
    std::unordered_map<std::string, ServiceContract> contracts_;
};

const char* serviceStrategyName(ServiceStrategy strategy) noexcept;

}  // namespace mosaic::compatibility
